package keychain

import (
	"errors"
	"sync"
	"sync/atomic"
)

// A SecureEnclaveKey is an ECDSA P-256 private key that lives inside the
// Secure Enclave: it cannot be exported, only used to sign.
//
// The key is not stored in any keychain. A permanent Secure Enclave key needs
// a keychain-access-groups entitlement (SecItemAdd answers -34018 to an
// unsigned binary), which a root daemon shipped as a bare executable cannot
// carry. Instead the key is created non-permanent and its opaque token
// representation, [SecureEnclaveKey.Blob], is kept by the caller (a root-only
// file, mode 0600). The blob is a wrapped handle: it is useless on any other
// machine, and on this one it only lets a process ask the Secure Enclave to
// sign. [LoadSecureEnclaveKey] turns the blob back into a usable key.
//
//	k, err := keychain.NewSecureEnclaveKey()
//	os.WriteFile(path, k.Blob(), 0o600)
//	...
//	k, err = keychain.LoadSecureEnclaveKey(blob)
//	der, err := k.Sign(message)
//
// A SecureEnclaveKey is safe for concurrent use: Sign calls may overlap. Close
// never blocks: if a Sign is in flight, the reference is released when the last
// one returns (never, if Security.framework never returns). Sign after Close
// fails. Sign runs under the 30 s deadline of [LoadSecureEnclaveKey] and fails
// with Op "secureenclave-sign-timeout" past it.
//
// This was verified on a normal user session. Running as root, or before the
// first unlock after boot, has not been tested.
//
// All entry points return [ErrUnsupported] off darwin.
type SecureEnclaveKey struct {
	mu   sync.Mutex
	ref  uintptr // SecKeyRef, released by Close; guarded by mu
	blob []byte
	pub  []byte

	closed   bool // Close was called; guarded by mu
	inflight int  // Sign calls holding ref; guarded by mu; the last one out releases a closed key's ref

	signStuck atomic.Int32 // Sign calls past their deadline that have not returned
}

// ErrSecureEnclaveBlob is returned by [LoadSecureEnclaveKey] when the blob is
// empty, absurdly large, or is not a token representation this machine's
// Secure Enclave accepts. A daemon should treat it as "stop and tell an
// operator", not as licence to make a new key: the error code -3 (not
// available) is also what a Secure Enclave that is briefly unreachable can say.
// A damaged blob can also time out instead (an *Error with Op
// "secureenclave-load-timeout"); that is no more a licence to make a new key.
var ErrSecureEnclaveBlob = errors.New("keychain: invalid Secure Enclave key representation")

// maxSecureEnclaveBlob bounds the representation [LoadSecureEnclaveKey]
// accepts; real ones are a few hundred bytes.
const maxSecureEnclaveBlob = 4096

// Blob returns a copy of the opaque representation to persist.
func (k *SecureEnclaveKey) Blob() []byte { return append([]byte(nil), k.blob...) }

// PublicKey returns the public key in ANSI X9.63 uncompressed form
// (0x04 || X || Y, 65 bytes).
func (k *SecureEnclaveKey) PublicKey() []byte { return append([]byte(nil), k.pub...) }
