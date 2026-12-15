//go:build darwin

package keychain

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/go-macos/objc"
)

// kSecAccessControlPrivateKeyUsage: the access control a Secure Enclave key
// must carry to be used for signing.
const kSecAccessControlPrivateKeyUsage = 1 << 30

// kCFNumberSInt32Type.
const kCFNumberSInt32Type = 3

var (
	seOnce    sync.Once
	seLoadErr error

	cfNumberCreate func(alloc uintptr, typ int, p *int32) uintptr
	cfDictGetValue func(dict, key uintptr) uintptr
	cfErrorGetCode func(e uintptr) int

	secKeyCreateRandomKey            func(attrs uintptr, err *uintptr) uintptr
	secKeyCreateWithData             func(data, attrs uintptr, err *uintptr) uintptr
	secKeyCopyPublicKey              func(k uintptr) uintptr
	secKeyCopyExternalRepresentation func(k uintptr, err *uintptr) uintptr
	secKeyCopyAttributes             func(k uintptr) uintptr
	secKeyCreateSignature            func(k, alg, data uintptr, err *uintptr) uintptr

	kCFBooleanFalse                        uintptr
	kSecAttrKeyType                        uintptr
	kSecAttrKeyTypeECSECPrimeRandom        uintptr
	kSecAttrKeyClass                       uintptr
	kSecAttrKeyClassPrivate                uintptr
	kSecAttrKeySizeInBits                  uintptr
	kSecAttrTokenID                        uintptr
	kSecAttrTokenIDSecureEnclave           uintptr
	kSecAttrTokenOID                       uintptr
	kSecPrivateKeyAttrs                    uintptr
	kSecAttrIsPermanent                    uintptr
	kSecAttrAfterFirstUnlockThisDeviceOnly uintptr
	kSecKeyAlgorithmECDSAX962SHA256        uintptr
)

// seLib names the library a symbol lives in.
type seLib int

const (
	libCF seLib = iota
	libSec
)

// seSymbols lists everything the Secure Enclave API resolves: functions first,
// then the constants (resolved through symbolValue).
var seSymbols = []struct {
	lib  seLib
	name string
}{
	{libCF, "CFNumberCreate"},
	{libCF, "CFDictionaryGetValue"},
	{libCF, "CFErrorGetCode"},
	{libSec, "SecKeyCreateRandomKey"},
	{libSec, "SecKeyCreateWithData"},
	{libSec, "SecKeyCopyPublicKey"},
	{libSec, "SecKeyCopyExternalRepresentation"},
	{libSec, "SecKeyCopyAttributes"},
	{libSec, "SecKeyCreateSignature"},
	{libCF, "kCFBooleanFalse"},
	{libSec, "kSecAttrKeyType"},
	{libSec, "kSecAttrKeyTypeECSECPrimeRandom"},
	{libSec, "kSecAttrKeyClass"},
	{libSec, "kSecAttrKeyClassPrivate"},
	{libSec, "kSecAttrKeySizeInBits"},
	{libSec, "kSecAttrTokenID"},
	{libSec, "kSecAttrTokenIDSecureEnclave"},
	{libSec, "kSecAttrTokenOID"},
	{libSec, "kSecPrivateKeyAttrs"},
	{libSec, "kSecAttrIsPermanent"},
	{libSec, "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly"},
	{libSec, "kSecKeyAlgorithmECDSASignatureMessageX962SHA256"},
}

// resolveSE opens the two libraries and looks every symbol of seSymbols up,
// through open and lookup so a test can make any step fail. backendErr is the
// load error of the keychain backend the Secure Enclave API builds on.
func resolveSE(
	backendErr error,
	open func(path string) (uintptr, error),
	lookup func(h uintptr, name string) (uintptr, error),
) (map[string]uintptr, error) {
	if backendErr != nil {
		return nil, backendErr
	}
	cf, err := open(objc.CoreFoundation)
	if err != nil {
		return nil, fmt.Errorf("keychain: load CoreFoundation: %w", err)
	}
	sec, err := open(objc.Security)
	if err != nil {
		return nil, fmt.Errorf("keychain: load Security: %w", err)
	}
	addrs := make(map[string]uintptr, len(seSymbols))
	for _, s := range seSymbols {
		h := cf
		if s.lib == libSec {
			h = sec
		}
		p, err := lookup(h, s.name)
		if err != nil || p == 0 {
			return nil, fmt.Errorf("keychain: missing symbol %s", s.name)
		}
		addrs[s.name] = p
	}
	return addrs, nil
}

// loadSecureEnclave resolves the symbols the Secure Enclave API needs, once,
// on top of the CoreFoundation and Security handles of the keychain backend.
func loadSecureEnclave() error {
	seOnce.Do(func() {
		seLoadErr = bindSE(backendLoadErr,
			func(path string) (uintptr, error) {
				return purego.Dlopen(path, purego.RTLD_LAZY|purego.RTLD_GLOBAL)
			},
			func(h uintptr, name string) (uintptr, error) { return purego.Dlsym(h, name) },
			registerSE,
		)
	})
	return seLoadErr
}

// bindSE resolves the symbols and, only when every one was found, hands them
// to register.
func bindSE(
	backendErr error,
	open func(path string) (uintptr, error),
	lookup func(h uintptr, name string) (uintptr, error),
	register func(addrs map[string]uintptr),
) error {
	addrs, err := resolveSE(backendErr, open, lookup)
	if err != nil {
		return err
	}
	register(addrs)
	return nil
}

// registerSE binds the resolved addresses to the package's function and
// constant variables.
func registerSE(addrs map[string]uintptr) {
	fn := func(fptr any, name string) { purego.RegisterFunc(fptr, addrs[name]) }
	val := func(name string) uintptr { return symbolValue(addrs[name]) }
	fn(&cfNumberCreate, "CFNumberCreate")
	fn(&cfDictGetValue, "CFDictionaryGetValue")
	fn(&cfErrorGetCode, "CFErrorGetCode")
	fn(&secKeyCreateRandomKey, "SecKeyCreateRandomKey")
	fn(&secKeyCreateWithData, "SecKeyCreateWithData")
	fn(&secKeyCopyPublicKey, "SecKeyCopyPublicKey")
	fn(&secKeyCopyExternalRepresentation, "SecKeyCopyExternalRepresentation")
	fn(&secKeyCopyAttributes, "SecKeyCopyAttributes")
	fn(&secKeyCreateSignature, "SecKeyCreateSignature")
	kCFBooleanFalse = val("kCFBooleanFalse")
	kSecAttrKeyType = val("kSecAttrKeyType")
	kSecAttrKeyTypeECSECPrimeRandom = val("kSecAttrKeyTypeECSECPrimeRandom")
	kSecAttrKeyClass = val("kSecAttrKeyClass")
	kSecAttrKeyClassPrivate = val("kSecAttrKeyClassPrivate")
	kSecAttrKeySizeInBits = val("kSecAttrKeySizeInBits")
	kSecAttrTokenID = val("kSecAttrTokenID")
	kSecAttrTokenIDSecureEnclave = val("kSecAttrTokenIDSecureEnclave")
	kSecAttrTokenOID = val("kSecAttrTokenOID")
	kSecPrivateKeyAttrs = val("kSecPrivateKeyAttrs")
	kSecAttrIsPermanent = val("kSecAttrIsPermanent")
	kSecAttrAfterFirstUnlockThisDeviceOnly = val("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly")
	kSecKeyAlgorithmECDSAX962SHA256 = val("kSecKeyAlgorithmECDSASignatureMessageX962SHA256")
}

// seAPI is the set of CoreFoundation and Security calls the key code makes.
// Production uses [realSE]; a test substitutes a fake so that every failure
// path, which the real Secure Enclave will not produce on demand, is run.
type seAPI struct {
	acCreate       func(e *uintptr) uintptr
	newDict        func() uintptr
	dictSet        func(d, k, v uintptr)
	dictGet        func(d, k uintptr) uintptr
	numberCreate   func(bits int32) uintptr
	createRandom   func(attrs uintptr, e *uintptr) uintptr
	createWithData func(data, attrs uintptr, e *uintptr) uintptr
	copyPublic     func(k uintptr) uintptr
	copyExternal   func(k uintptr, e *uintptr) uintptr
	copyAttrs      func(k uintptr) uintptr
	sign           func(k, data uintptr, e *uintptr) uintptr
	dataCreate     func(b []byte) uintptr
	dataBytes      func(d uintptr) []byte
	release        func(cf uintptr)
	errCode        func(e uintptr) int
}

func realSE() seAPI {
	return seAPI{
		acCreate: func(e *uintptr) uintptr {
			return secACCreate(0, kSecAttrAfterFirstUnlockThisDeviceOnly, kSecAccessControlPrivateKeyUsage, e)
		},
		newDict: func() uintptr { return newDict() },
		dictSet: func(d, k, v uintptr) { cfDictSetValue(d, k, v) },
		dictGet: func(d, k uintptr) uintptr { return cfDictGetValue(d, k) },
		numberCreate: func(bits int32) uintptr {
			return cfNumberCreate(0, kCFNumberSInt32Type, &bits)
		},
		createRandom: func(attrs uintptr, e *uintptr) uintptr { return secKeyCreateRandomKey(attrs, e) },
		createWithData: func(data, attrs uintptr, e *uintptr) uintptr {
			return secKeyCreateWithData(data, attrs, e)
		},
		copyPublic:   func(k uintptr) uintptr { return secKeyCopyPublicKey(k) },
		copyExternal: func(k uintptr, e *uintptr) uintptr { return secKeyCopyExternalRepresentation(k, e) },
		copyAttrs:    func(k uintptr) uintptr { return secKeyCopyAttributes(k) },
		sign: func(k, data uintptr, e *uintptr) uintptr {
			return secKeyCreateSignature(k, kSecKeyAlgorithmECDSAX962SHA256, data, e)
		},
		dataCreate: func(b []byte) uintptr {
			var p *byte
			if len(b) > 0 {
				p = &b[0]
			} else {
				p = new(byte)
			}
			d := cfDataCreate(0, p, len(b))
			runtime.KeepAlive(b)
			return d
		},
		dataBytes: func(d uintptr) []byte {
			n := cfDataGetLength(d)
			out := make([]byte, n)
			if n > 0 {
				copy(out, unsafe.Slice(cfDataGetBytePtr(d), n))
			}
			return out
		},
		release: func(cf uintptr) { cfRelease(cf) },
		errCode: func(e uintptr) int { return cfErrorGetCode(e) },
	}
}

// se is the API in use; tests replace it.
var se = realSE()

// seLoader makes the real symbols available; tests replace it.
var seLoader = loadSecureEnclave

// cfError turns a CFError out-parameter into an *Error and releases it.
func cfError(op string, e uintptr) error {
	st := int32(-1)
	if e != 0 {
		st = int32(se.errCode(e))
		se.release(e)
	}
	return &Error{Op: op, Status: st}
}

// NewSecureEnclaveKey creates a fresh P-256 key inside the Secure Enclave.
// It fails with an *Error when this machine has none (no T2 or Apple silicon
// chip), or when the caller may not use it.
//
// The creation runs under the same deadline as [LoadSecureEnclaveKey]: past it
// the call returns an *Error with Op "secureenclave-create-timeout" (after a
// hung load the Secure Enclave can block creation for at least 30 minutes), and a key that
// arrives late is closed. While an earlier call is still stuck, a new call
// returns the same timeout error at once, without starting any work. While an
// earlier call is merely in flight (not yet past the deadline), a new call
// returns an *Error with Op "secureenclave-busy" at once: only one load or
// creation runs at a time. That is not a verdict of the hardware and not a
// licence to make a new key; retry later.
func NewSecureEnclaveKey() (*SecureEnclaveKey, error) {
	if err := seLoader(); err != nil {
		return nil, err
	}
	return boundedSecureEnclave("secureenclave-create-timeout", createSecureEnclaveKey)
}

func createSecureEnclaveKey() (*SecureEnclaveKey, error) {
	var acErr uintptr
	ac := se.acCreate(&acErr)
	if ac == 0 {
		return nil, cfError("secureenclave-access-control", acErr)
	}
	defer se.release(ac)

	size := se.numberCreate(256)
	if size == 0 {
		return nil, &Error{Op: "secureenclave-number", Status: -1}
	}
	defer se.release(size)

	priv := se.newDict()
	if priv == 0 {
		return nil, &Error{Op: "secureenclave-dict", Status: -1}
	}
	defer se.release(priv)
	se.dictSet(priv, kSecAttrIsPermanent, kCFBooleanFalse)
	se.dictSet(priv, kSecAttrAccessControl, ac)

	attrs := se.newDict()
	if attrs == 0 {
		return nil, &Error{Op: "secureenclave-dict", Status: -1}
	}
	defer se.release(attrs)
	se.dictSet(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
	se.dictSet(attrs, kSecAttrKeySizeInBits, size)
	se.dictSet(attrs, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave)
	se.dictSet(attrs, kSecPrivateKeyAttrs, priv)

	var e uintptr
	ref := se.createRandom(attrs, &e)
	if ref == 0 {
		return nil, cfError("secureenclave-create", e)
	}
	// The token OID of a Secure Enclave key is its wrapped representation.
	at := se.copyAttrs(ref)
	if at == 0 {
		se.release(ref)
		return nil, &Error{Op: "secureenclave-attributes", Status: -1}
	}
	defer se.release(at)
	oid := se.dictGet(at, kSecAttrTokenOID)
	if oid == 0 {
		se.release(ref)
		return nil, &Error{Op: "secureenclave-blob", Status: -1}
	}
	return finishSecureEnclaveKey(ref, se.dataBytes(oid))
}

// LoadSecureEnclaveKey reopens a key from the [SecureEnclaveKey.Blob] of an
// earlier NewSecureEnclaveKey on this machine. The key is proved to sign once
// before it is returned. A blob made on another machine, or damaged, usually
// fails with [ErrSecureEnclaveBlob]; any other failure keeps its status in an
// *Error.
//
// A damaged blob does NOT always give [ErrSecureEnclaveBlob]. Measured on a
// real Secure Enclave over a 324-byte blob with bit 0 of each byte flipped
// in turn (324 cases, not all 2592 single-bit flips): 256
// refused, 62 made Security.framework block (the call was not instrumented
// below the whole load, so the blocking function is not known: SecKeyCreateWithData,
// the public-key copies or the probe signature), always the same ones: the
// last 62 bytes, and 6 still loaded and signed with the
// original public key. The whole load, including the public-key copies and the
// probe signature, therefore runs under a deadline (30 s): past
// it the call returns an *Error with Op "secureenclave-load-timeout". Only one
// load or creation runs at a time; a call that finds another in flight returns
// an *Error with Op "secureenclave-busy" at once.
//
// Neither error proves by itself that the key is gone: see
// [ErrSecureEnclaveBlob]. A caller must not make a new key on a timeout, and
// must not retry a timeout in a loop: each timed-out call keeps one goroutine
// and one OS thread until Security.framework returns, perhaps never. While any
// such call is still stuck, further loads and creations return the timeout
// error at once, without starting another. After a real hang the Secure
// Enclave may also block or refuse new keys for a while.
func LoadSecureEnclaveKey(blob []byte) (*SecureEnclaveKey, error) {
	if len(blob) == 0 || len(blob) > maxSecureEnclaveBlob {
		return nil, ErrSecureEnclaveBlob
	}
	if err := seLoader(); err != nil {
		return nil, err
	}
	own := append([]byte(nil), blob...)
	return boundedSecureEnclave("secureenclave-load-timeout", func() (*SecureEnclaveKey, error) {
		return loadSecureEnclaveKey(own)
	})
}

// stuckSecureEnclave counts the abandoned calls that have not returned yet.
var stuckSecureEnclave atomic.Int32

// seSlot holds one token while a load or creation is in flight, from its start
// until f returns (an abandoned call keeps it), so at most one call into
// Security.framework exists at a time and concurrent callers cannot each pin
// an OS thread inside the deadline window.
var seSlot = make(chan struct{}, 1)

// boundedSecureEnclave runs f under the deadline, one call at a time. A call
// that finds another in flight returns an *Error with Op "secureenclave-busy"
// at once: that is not a verdict of the hardware, and not a timeout. While an
// abandoned call is still stuck, the refusal is the timeout error instead.
func boundedSecureEnclave(timeoutOp string, f func() (*SecureEnclaveKey, error)) (*SecureEnclaveKey, error) {
	select {
	case seSlot <- struct{}{}:
	default:
		if stuckSecureEnclave.Load() > 0 {
			return nil, &Error{Op: timeoutOp, Status: -1}
		}
		return nil, &Error{Op: "secureenclave-busy", Status: -1}
	}
	type result struct {
		k   *SecureEnclaveKey
		err error
	}
	var mu sync.Mutex
	abandoned := false
	done := make(chan result, 1)
	timeout := secureEnclaveLoadTimeout
	go func() {
		k, err := f()
		mu.Lock()
		defer mu.Unlock()
		if abandoned {
			if k != nil {
				k.Close()
			}
			stuckSecureEnclave.Add(-1)
			<-seSlot
			abandonedHook()
			return
		}
		<-seSlot
		done <- result{k, err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.k, r.err
	case <-timer.C:
		mu.Lock()
		defer mu.Unlock()
		select {
		case r := <-done: // finished just as the timer fired
			return r.k, r.err
		default:
		}
		abandoned = true
		stuckSecureEnclave.Add(1)
		return nil, &Error{Op: timeoutOp, Status: -1}
	}
}

// secureEnclaveLoadTimeout bounds LoadSecureEnclaveKey and NewSecureEnclaveKey;
// tests shrink it.
var secureEnclaveLoadTimeout = 30 * time.Second

// abandonedHook runs once an abandoned load has cleaned up; tests wait on it.
var abandonedHook = func() {}

func loadSecureEnclaveKey(blob []byte) (*SecureEnclaveKey, error) {
	oid := se.dataCreate(blob)
	if oid == 0 {
		return nil, &Error{Op: "secureenclave-data", Status: -1}
	}
	defer se.release(oid)
	empty := se.dataCreate(nil)
	if empty == 0 {
		return nil, &Error{Op: "secureenclave-data", Status: -1}
	}
	defer se.release(empty)

	attrs := se.newDict()
	if attrs == 0 {
		return nil, &Error{Op: "secureenclave-dict", Status: -1}
	}
	defer se.release(attrs)
	se.dictSet(attrs, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom)
	se.dictSet(attrs, kSecAttrKeyClass, kSecAttrKeyClassPrivate)
	se.dictSet(attrs, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave)
	se.dictSet(attrs, kSecAttrTokenOID, oid)

	var e uintptr
	ref := se.createWithData(empty, attrs, &e)
	if ref == 0 {
		return nil, loadError(e)
	}
	k, err := finishSecureEnclaveKey(ref, blob)
	if err != nil {
		// A reference made from the blob that cannot give its public key
		// means the blob is bad.
		return nil, ErrSecureEnclaveBlob
	}
	// A damaged blob can still yield a key reference (and even the original
	// public key) that the Secure Enclave then refuses to use. Prove the key
	// signs before handing it out.
	if _, perr := k.signNow(probeMessage); perr != nil {
		k.Close()
		return nil, probeError(perr)
	}
	return k, nil
}

// probeMessage is signed once by LoadSecureEnclaveKey to prove the key works.
var probeMessage = []byte("keychain secure enclave load probe")

// probeError classifies a failed probe signature like a failed load: the codes
// of a key the token does not recognise mean a bad blob, anything else keeps
// its status.
func probeError(err error) error {
	var e *Error
	if errors.As(err, &e) && blobCode(e.Status) {
		return ErrSecureEnclaveBlob
	}
	return err
}

func blobCode(code int32) bool {
	switch code {
	case errSecParam, errSecNotAvailable, errSecBlob, errSecSignBlob, errSecDecode, errSecInvalidData, errSecItemNotFound:
		return true
	}
	return false
}

// loadError turns the CFError of a failed load into an error. Only the codes
// that mean "this is not a token representation" become ErrSecureEnclaveBlob;
// anything else (a permission or availability failure) keeps its status, so a
// caller does not mistake it for a damaged blob and replace the key.
func loadError(e uintptr) error {
	if e == 0 {
		return &Error{Op: "secureenclave-load", Status: -1}
	}
	code := int32(se.errCode(e))
	se.release(e)
	if blobCode(code) {
		return ErrSecureEnclaveBlob
	}
	return &Error{Op: "secureenclave-load", Status: code}
}

// Security.framework status codes that mean a malformed or unknown key
// representation.
const (
	errSecParam        = -50
	errSecNotAvailable = -3  // what the token answers for an unknown token OID
	errSecBlob         = -8  // what it answers for a truncated or damaged blob
	errSecSignBlob     = -10 // a damaged blob that loaded, then failed to sign (seen on a bit flip)
	errSecDecode       = -26275
	errSecInvalidData  = -67673
)

// finishSecureEnclaveKey reads the public key of ref and takes ownership of it.
func finishSecureEnclaveKey(ref uintptr, blob []byte) (*SecureEnclaveKey, error) {
	pub := se.copyPublic(ref)
	if pub == 0 {
		se.release(ref)
		return nil, &Error{Op: "secureenclave-public", Status: -1}
	}
	defer se.release(pub)
	var e uintptr
	d := se.copyExternal(pub, &e)
	if d == 0 {
		se.release(ref)
		return nil, cfError("secureenclave-public", e)
	}
	defer se.release(d)
	x963 := se.dataBytes(d)
	if len(x963) != 65 || x963[0] != 4 {
		se.release(ref)
		return nil, &Error{Op: "secureenclave-public", Status: -1}
	}
	return &SecureEnclaveKey{ref: ref, blob: blob, pub: x963}, nil
}

// Sign signs message with ECDSA over its SHA-256 digest inside the Secure
// Enclave and returns the signature in ASN.1 DER form, which
// ecdsa.VerifyASN1 verifies against the SHA-256 of message.
//
// The call runs under the 30 s deadline: past it Sign returns an *Error with
// Op "secureenclave-sign-timeout", and while any timed-out call is still stuck
// further Sign calls on this key return the same error at once, so a caller
// retrying after a timeout pins no further thread. Sign calls that overlap before any
// has timed out each hold a thread until they return or time out.
func (k *SecureEnclaveKey) Sign(message []byte) ([]byte, error) {
	if k.signStuck.Load() > 0 {
		return nil, &Error{Op: "secureenclave-sign-timeout", Status: -1}
	}
	type result struct {
		sig []byte
		err error
	}
	var mu sync.Mutex
	abandoned := false
	done := make(chan result, 1)
	go func() {
		sig, err := k.signNow(message)
		mu.Lock()
		defer mu.Unlock()
		if abandoned {
			k.signStuck.Add(-1)
			return
		}
		done <- result{sig, err}
	}()
	timer := time.NewTimer(secureEnclaveLoadTimeout)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.sig, r.err
	case <-timer.C:
		mu.Lock()
		defer mu.Unlock()
		select {
		case r := <-done:
			return r.sig, r.err
		default:
		}
		abandoned = true
		k.signStuck.Add(1)
		return nil, &Error{Op: "secureenclave-sign-timeout", Status: -1}
	}
}

// signNow signs without a deadline; the load probe uses it, already under the
// deadline of the load.
func (k *SecureEnclaveKey) signNow(message []byte) ([]byte, error) {
	ref := k.acquire()
	if ref == 0 {
		return nil, &Error{Op: "secureenclave-sign", Status: -1}
	}
	defer k.leave()
	if len(message) == 0 {
		return nil, &Error{Op: "secureenclave-sign", Status: -50}
	}
	d := se.dataCreate(message)
	if d == 0 {
		return nil, &Error{Op: "secureenclave-data", Status: -1}
	}
	defer se.release(d)
	var e uintptr
	sig := se.sign(ref, d, &e)
	if sig == 0 {
		return nil, cfError("secureenclave-sign", e)
	}
	defer se.release(sig)
	return se.dataBytes(sig), nil
}

// Close releases the key reference. The key itself survives in the Secure
// Enclave and can be reopened from its blob. Close never blocks: while a Sign
// is in flight the reference is released when the last one returns.
func (k *SecureEnclaveKey) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.closed = true
	k.releaseIfIdle()
}

// acquire registers a Sign in flight and returns the reference, or 0 when the
// key is closed. The mutex is held only for this bookkeeping, never across a
// call into Security.framework, so Close cannot block behind a hung Sign.
func (k *SecureEnclaveKey) acquire() uintptr {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || k.ref == 0 {
		return 0
	}
	k.inflight++
	return k.ref
}

// leave ends a Sign in flight; the last one out releases the reference of a
// key that was closed meanwhile.
func (k *SecureEnclaveKey) leave() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.inflight--
	k.releaseIfIdle()
}

// releaseIfIdle releases the reference once the key is closed and no Sign
// holds it. k.mu must be held.
func (k *SecureEnclaveKey) releaseIfIdle() {
	if k.closed && k.inflight == 0 && k.ref != 0 {
		se.release(k.ref)
		k.ref = 0
	}
}
