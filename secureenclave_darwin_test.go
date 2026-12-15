//go:build darwin

package keychain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"os"
	"testing"
	"time"
)

// newKeyOrSkip creates a key, skipping where there is no Secure Enclave (a
// virtual machine, an Intel Mac without T2).
func newKeyOrSkip(t *testing.T) *SecureEnclaveKey {
	t.Helper()
	k, err := NewSecureEnclaveKey()
	if err != nil {
		t.Skipf("no usable Secure Enclave here: %v", err)
	}
	t.Cleanup(k.Close)
	return k
}

func verify(t *testing.T, pub, msg, der []byte) bool {
	t.Helper()
	x, y := elliptic.Unmarshal(elliptic.P256(), pub)
	if x == nil {
		t.Fatalf("public key %x is not a P-256 point", pub)
	}
	h := sha256.Sum256(msg)
	return ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, h[:], der)
}

func TestSecureEnclaveSignVerifyReload(t *testing.T) {
	k := newKeyOrSkip(t)
	msg := []byte("claimward device proof")
	der, err := k.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !verify(t, k.PublicKey(), msg, der) {
		t.Fatal("signature does not verify")
	}
	if verify(t, k.PublicKey(), []byte("another message"), der) {
		t.Fatal("signature verifies for another message")
	}

	// Persist and reload: same key, not a new one.
	path := t.TempDir() + "/key"
	if err := os.WriteFile(path, k.Blob(), 0o600); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadSecureEnclaveKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	defer k2.Close()
	if string(k2.PublicKey()) != string(k.PublicKey()) {
		t.Fatal("reloaded key has a different public key")
	}
	der2, err := k2.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if !verify(t, k.PublicKey(), msg, der2) {
		t.Fatal("reloaded key's signature does not verify under the original public key")
	}
}

func TestSecureEnclaveDistinctKeys(t *testing.T) {
	a, b := newKeyOrSkip(t), newKeyOrSkip(t)
	if string(a.PublicKey()) == string(b.PublicKey()) {
		t.Fatal("two keys share a public key")
	}
}

func TestSecureEnclaveBadBlob(t *testing.T) {
	newKeyOrSkip(t)
	for name, blob := range map[string][]byte{
		"empty":   nil,
		"garbage": []byte("not a token representation"),
		"huge":    make([]byte, maxSecureEnclaveBlob+1),
	} {
		if _, err := LoadSecureEnclaveKey(blob); !errors.Is(err, ErrSecureEnclaveBlob) {
			t.Errorf("%s: err = %v, want ErrSecureEnclaveBlob", name, err)
		}
	}
}

func TestSecureEnclaveSignEmpty(t *testing.T) {
	k := newKeyOrSkip(t)
	if _, err := k.Sign(nil); err == nil {
		t.Fatal("empty message signed")
	}
}

// TestSecureEnclaveFlippedBlob: a blob with one damaged byte either fails to
// load or yields a key that signs; never a key that cannot.
func TestSecureEnclaveFlippedBlob(t *testing.T) {
	k := newKeyOrSkip(t)
	blob := k.Blob()
	old := secureEnclaveLoadTimeout
	secureEnclaveLoadTimeout = time.Second
	defer func() { secureEnclaveLoadTimeout = old }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		var bad_, hung, good int
		defer func() { t.Logf("%d bytes: %d refused, %d timed out, %d still signed", len(blob), bad_, hung, good) }()
		for i := 0; i < len(blob); i++ {
			bad := append([]byte(nil), blob...)
			bad[i] ^= 0x01
			got, err := LoadSecureEnclaveKey(bad)
			if err != nil {
				switch {
				case errors.Is(err, ErrSecureEnclaveBlob):
					bad_++
				case isOp(err, "secureenclave-load-timeout"):
					hung++ // Security.framework blocked: bounded, and not a "bad blob" verdict
				default:
					t.Errorf("byte %d: %v, want ErrSecureEnclaveBlob or a timeout", i, err)
				}
				continue
			}
			good++
			if _, err := got.Sign([]byte("m")); err != nil {
				t.Errorf("byte %d: loaded a key that cannot sign: %v", i, err)
			}
			got.Close()
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Minute):
		t.Fatal("LoadSecureEnclaveKey did not return within 10 minutes")
	}
}
