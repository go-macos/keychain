//go:build darwin

package keychain

import (
	"bytes"
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-macos/objc"
)

// fakeSE is a seAPI whose calls can be made to fail one at a time. It tracks
// every handle it hands out, so a test can assert that an error path released
// everything it acquired, and none twice.
type fakeSE struct {
	t     *testing.T
	next  uintptr
	live  map[uintptr]bool
	data  map[uintptr][]byte
	calls int

	failOp       string // the operation that returns 0
	failDataCall int    // 1-based dataCreate call that returns 0
	dataCalls    int
	errHandle    bool // a failing call also hands back a CFError
	code         int  // the code errCode reports; fakeErrCode when 0
	failDictCall int  // 1-based newDict call that returns 0
	dictCalls    int
	signHook     func()
	createHook   func()
	failSignCall int // 1-based sign call that returns 0
	signCalls    int

	pub []byte // the X9.63 bytes copyExternal returns
	sig []byte
	oid []byte
}

const (
	fakeOIDHandle = 9999
	fakeErrCode   = 77
)

func goodPub() []byte {
	p := make([]byte, 65)
	p[0] = 4
	for i := 1; i < len(p); i++ {
		p[i] = byte(i)
	}
	return p
}

// installFake swaps the API and the loader for a fake and restores them.
func installFake(t *testing.T) *fakeSE {
	t.Helper()
	f := &fakeSE{
		t: t, next: 100, live: map[uintptr]bool{}, data: map[uintptr][]byte{},
		pub: goodPub(), sig: []byte{0x30, 0x06, 1, 2, 3}, oid: []byte("wrapped-key"),
	}
	oldSE, oldLoader := se, seLoader
	se = f.api()
	seLoader = func() error { f.calls++; return nil }
	t.Cleanup(func() { se, seLoader = oldSE, oldLoader })
	return f
}

func (f *fakeSE) alloc(data []byte) uintptr {
	f.next++
	f.live[f.next] = true
	if data != nil {
		f.data[f.next] = data
	}
	return f.next
}

// op returns a fresh handle, or 0 (and a CFError when asked) if op is the one
// to fail.
func (f *fakeSE) op(name string, e *uintptr, data []byte) uintptr {
	f.calls++
	if f.failOp == name {
		if e != nil && f.errHandle {
			*e = f.alloc(nil)
		}
		return 0
	}
	return f.alloc(data)
}

func (f *fakeSE) api() seAPI {
	return seAPI{
		acCreate: func(e *uintptr) uintptr { return f.op("acCreate", e, nil) },
		newDict: func() uintptr {
			f.dictCalls++
			if f.dictCalls == f.failDictCall {
				f.calls++
				return 0
			}
			return f.op("newDict", nil, nil)
		},
		dictSet:      func(d, k, v uintptr) { f.calls++ },
		numberCreate: func(bits int32) uintptr { return f.op("numberCreate", nil, nil) },
		dictGet: func(d, k uintptr) uintptr {
			f.calls++
			if f.failOp == "dictGet" {
				return 0
			}
			f.data[fakeOIDHandle] = f.oid
			return fakeOIDHandle
		},
		createRandom: func(a uintptr, e *uintptr) uintptr {
			if f.createHook != nil {
				f.createHook()
			}
			return f.op("createRandom", e, nil)
		},
		createWithData: func(d, a uintptr, e *uintptr) uintptr { return f.op("createWithData", e, nil) },
		copyPublic:     func(k uintptr) uintptr { return f.op("copyPublic", nil, nil) },
		copyExternal:   func(k uintptr, e *uintptr) uintptr { return f.op("copyExternal", e, f.pub) },
		copyAttrs:      func(k uintptr) uintptr { return f.op("copyAttrs", nil, nil) },
		sign: func(k, d uintptr, e *uintptr) uintptr {
			if f.signHook != nil {
				f.signHook()
			}
			f.signCalls++
			if f.signCalls == f.failSignCall {
				f.calls++
				return 0
			}
			return f.op("sign", e, f.sig)
		},
		dataCreate: func(b []byte) uintptr {
			f.calls++
			f.dataCalls++
			if f.dataCalls == f.failDataCall {
				return 0
			}
			return f.alloc(append([]byte{}, b...))
		},
		dataBytes: func(d uintptr) []byte { f.calls++; return f.data[d] },
		release: func(cf uintptr) {
			f.calls++
			if cf == 0 || !f.live[cf] {
				f.t.Errorf("release of %d: zero or not live (double release)", cf)
				return
			}
			delete(f.live, cf)
		},
		errCode: func(e uintptr) int {
			f.calls++
			if f.code != 0 {
				return f.code
			}
			return fakeErrCode
		},
	}
}

func (f *fakeSE) assertNoLeak() {
	f.t.Helper()
	if len(f.live) != 0 {
		f.t.Errorf("handles leaked: %v", f.live)
	}
}

func wantOp(t *testing.T, err error, op string) *Error {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("err = %v, want *Error op %s", err, op)
	}
	if e.Op != op {
		t.Fatalf("op = %q, want %q", e.Op, op)
	}
	return e
}

func TestFakeNewFailures(t *testing.T) {
	for _, c := range []struct {
		fail, op string
		status   int32
	}{
		{"acCreate", "secureenclave-access-control", fakeErrCode},
		{"numberCreate", "secureenclave-number", -1},
		{"createRandom", "secureenclave-create", fakeErrCode},
		{"copyAttrs", "secureenclave-attributes", -1},
		{"dictGet", "secureenclave-blob", -1},
		{"copyPublic", "secureenclave-public", -1},
		{"copyExternal", "secureenclave-public", fakeErrCode},
	} {
		f := installFake(t)
		f.failOp, f.errHandle = c.fail, true
		k, err := NewSecureEnclaveKey()
		if k != nil {
			t.Fatalf("%s: got a key", c.fail)
		}
		if e := wantOp(t, err, c.op); e.Status != c.status {
			t.Errorf("%s: status = %d, want %d", c.fail, e.Status, c.status)
		}
		f.assertNoLeak()
	}
}

// A failed dictionary allocation, first (private attrs) or second (key attrs).
func TestFakeNewDictFailures(t *testing.T) {
	for call := 1; call <= 2; call++ {
		f := installFake(t)
		f.failDictCall = call
		k, err := NewSecureEnclaveKey()
		if k != nil {
			t.Fatalf("dict call %d: got a key", call)
		}
		wantOp(t, err, "secureenclave-dict")
		f.assertNoLeak()
	}
}

func TestFakeNewWithoutErrorHandle(t *testing.T) {
	f := installFake(t)
	f.failOp = "createRandom" // no CFError handed back
	_, err := NewSecureEnclaveKey()
	if e := wantOp(t, err, "secureenclave-create"); e.Status != -1 {
		t.Errorf("status = %d, want -1", e.Status)
	}
	f.assertNoLeak()
}

func TestFakeNewLoaderError(t *testing.T) {
	f := installFake(t)
	boom := errors.New("no symbols")
	seLoader = func() error { f.calls++; return boom }
	if _, err := NewSecureEnclaveKey(); !errors.Is(err, boom) {
		t.Fatalf("New err = %v", err)
	}
	if _, err := LoadSecureEnclaveKey([]byte("x")); !errors.Is(err, boom) {
		t.Fatalf("Load err = %v", err)
	}
	if f.calls != 2 { // the two loader calls only
		t.Errorf("calls = %d, want 2: nothing may run after a failed load", f.calls)
	}
}

func TestFakeNewSuccess(t *testing.T) {
	f := installFake(t)
	k, err := NewSecureEnclaveKey()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.PublicKey(), goodPub()) || !bytes.Equal(k.Blob(), f.oid) {
		t.Errorf("pub %x blob %q", k.PublicKey(), k.Blob())
	}
	if len(f.live) != 1 || !f.live[k.ref] {
		t.Errorf("live = %v, want only the key ref %d", f.live, k.ref)
	}
	k.Close()
	k.Close()
	f.assertNoLeak()
}

func TestFakeBadPublicKey(t *testing.T) {
	for name, pub := range map[string][]byte{
		"short":        goodPub()[:64],
		"long":         append(goodPub(), 0),
		"compressed":   append([]byte{2}, goodPub()[1:]...),
		"uncompressed": append([]byte{4}, goodPub()[1:64]...),
	} {
		f := installFake(t)
		f.pub = pub
		if _, err := NewSecureEnclaveKey(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		f.assertNoLeak()
	}
}

func TestFakeLoadRefusesBadSizeBeforeAnyCall(t *testing.T) {
	f := installFake(t)
	for name, blob := range map[string][]byte{"nil": nil, "empty": {}, "huge": make([]byte, maxSecureEnclaveBlob+1)} {
		if _, err := LoadSecureEnclaveKey(blob); !errors.Is(err, ErrSecureEnclaveBlob) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if f.calls != 0 {
		t.Errorf("%d calls made for a blob of the wrong size", f.calls)
	}
	// The largest accepted size goes through.
	k, err := LoadSecureEnclaveKey(make([]byte, maxSecureEnclaveBlob))
	if err != nil {
		t.Fatalf("max size refused: %v", err)
	}
	k.Close()
	f.assertNoLeak()
}

func TestFakeLoadFailures(t *testing.T) {
	blob := []byte("a blob")
	for _, c := range []struct {
		name  string
		setup func(f *fakeSE)
		check func(error) bool
	}{
		{"first data", func(f *fakeSE) { f.failDataCall = 1 }, func(e error) bool { return isOp(e, "secureenclave-data") }},
		{"second data", func(f *fakeSE) { f.failDataCall = 2 }, func(e error) bool { return isOp(e, "secureenclave-data") }},
		{"createWithData no error", func(f *fakeSE) { f.failOp = "createWithData" }, func(e error) bool { return isOp(e, "secureenclave-load") }},
		{"createWithData other code", func(f *fakeSE) { f.failOp, f.errHandle = "createWithData", true }, func(e error) bool {
			var x *Error
			return !errors.Is(e, ErrSecureEnclaveBlob) && errors.As(e, &x) && x.Op == "secureenclave-load" && x.Status == fakeErrCode
		}},
		{"createWithData param", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "createWithData", true, errSecParam }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"createWithData not available", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "createWithData", true, errSecNotAvailable }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"createWithData decode", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "createWithData", true, errSecDecode }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"createWithData invalid data", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "createWithData", true, errSecInvalidData }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"createWithData not found", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "createWithData", true, int(errSecItemNotFound) }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"createWithData damaged blob", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "createWithData", true, errSecBlob }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"probe sign fails, no status", func(f *fakeSE) { f.failSignCall = 1 }, func(e error) bool {
			var x *Error
			return !errors.Is(e, ErrSecureEnclaveBlob) && errors.As(e, &x) && x.Status == -1
		}},
		{"probe sign other code", func(f *fakeSE) { f.failOp, f.errHandle = "sign", true }, func(e error) bool {
			var x *Error
			return !errors.Is(e, ErrSecureEnclaveBlob) && errors.As(e, &x) && x.Status == fakeErrCode
		}},
		{"probe sign blob code", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "sign", true, errSecBlob }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"probe sign damaged blob code", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "sign", true, errSecSignBlob }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"probe sign not found", func(f *fakeSE) { f.failOp, f.errHandle, f.code = "sign", true, int(errSecItemNotFound) }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"newDict", func(f *fakeSE) { f.failOp = "newDict" }, func(e error) bool { return isOp(e, "secureenclave-dict") }},
		{"copyPublic is a bad blob", func(f *fakeSE) { f.failOp = "copyPublic" }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"copyExternal is a bad blob", func(f *fakeSE) { f.failOp, f.errHandle = "copyExternal", true }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
		{"bad public key is a bad blob", func(f *fakeSE) { f.pub = []byte{1, 2, 3} }, func(e error) bool { return errors.Is(e, ErrSecureEnclaveBlob) }},
	} {
		f := installFake(t)
		c.setup(f)
		k, err := LoadSecureEnclaveKey(blob)
		if k != nil || err == nil || !c.check(err) {
			t.Errorf("%s: key %v err %v", c.name, k, err)
		}
		f.assertNoLeak()
	}
}

func TestFakeLoadTimeout(t *testing.T) {
	f := installFake(t)
	old, oldHook := secureEnclaveLoadTimeout, abandonedHook
	defer func() { secureEnclaveLoadTimeout, abandonedHook = old, oldHook }()
	secureEnclaveLoadTimeout = 50 * time.Millisecond
	proceed := make(chan struct{})
	closed := make(chan struct{})
	abandonedHook = func() { close(closed) }
	f.signHook = func() { <-proceed } // the probe signature hangs
	k, err := LoadSecureEnclaveKey([]byte("a blob"))
	if k != nil || !isOp(err, "secureenclave-load-timeout") || errors.Is(err, ErrSecureEnclaveBlob) {
		t.Fatalf("key %v err %v", k, err)
	}
	// While the call is stuck, a retry fails at once: no new goroutine, no
	// new call into Security.framework.
	seLoader = func() error { return nil } // the stuck worker owns f's counters
	goroutines := runtime.NumGoroutine()
	if k, err := LoadSecureEnclaveKey([]byte("a blob")); k != nil || !isOp(err, "secureenclave-load-timeout") {
		t.Fatalf("retry: key %v err %v", k, err)
	}
	if k, err := NewSecureEnclaveKey(); k != nil || !isOp(err, "secureenclave-create-timeout") {
		t.Fatalf("create while stuck: key %v err %v", k, err)
	}
	if n := runtime.NumGoroutine(); n != goroutines {
		t.Errorf("a refused call started a goroutine: %d, was %d", n, goroutines)
	}
	close(proceed)
	<-closed // the late key was closed, not leaked
	f.assertNoLeak()
	if n := stuckSecureEnclave.Load(); n != 0 {
		t.Errorf("stuck counter %d after the abandoned call returned", n)
	}
	// Once it has returned, loading works again.
	f.signHook = nil
	k, err = LoadSecureEnclaveKey([]byte("a blob"))
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	f.assertNoLeak()
}

func TestFakeCreateTimeout(t *testing.T) {
	f := installFake(t)
	old, oldHook := secureEnclaveLoadTimeout, abandonedHook
	defer func() { secureEnclaveLoadTimeout, abandonedHook = old, oldHook }()
	secureEnclaveLoadTimeout = 50 * time.Millisecond
	proceed := make(chan struct{})
	closed := make(chan struct{})
	abandonedHook = func() { close(closed) }
	f.createHook = func() { <-proceed }
	k, err := NewSecureEnclaveKey()
	if k != nil || !isOp(err, "secureenclave-create-timeout") {
		t.Fatalf("key %v err %v", k, err)
	}
	close(proceed)
	<-closed // the late key was closed
	f.assertNoLeak()
}

// TestFakeConcurrentCallsRefusedAtOnce: while one creation is in flight (well
// inside the deadline), every concurrent load or creation is refused at once
// with the busy Op, and none reaches Security.framework.
func TestFakeConcurrentCallsRefusedAtOnce(t *testing.T) {
	f := installFake(t)
	oldTimeout := secureEnclaveLoadTimeout
	defer func() { secureEnclaveLoadTimeout = oldTimeout }()
	secureEnclaveLoadTimeout = 30 * time.Second
	seLoader = func() error { return nil } // concurrent callers must not touch f's counters
	var entered atomic.Int32
	inHook, proceed := make(chan struct{}), make(chan struct{})
	f.createHook = func() {
		if entered.Add(1) == 1 {
			close(inHook)
		}
		<-proceed
	}
	first := make(chan error, 1)
	go func() {
		k, err := NewSecureEnclaveKey()
		if k != nil {
			k.Close()
		}
		first <- err
	}()
	<-inHook

	const n = 8
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			var err error
			if i%2 == 0 {
				_, err = NewSecureEnclaveKey()
			} else {
				_, err = LoadSecureEnclaveKey([]byte("a blob"))
			}
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if !isOp(err, "secureenclave-busy") {
			t.Errorf("concurrent call: %v, want Op secureenclave-busy", err)
		}
	}
	if c := entered.Load(); c != 1 {
		t.Errorf("%d calls reached Security.framework, want 1", c)
	}
	close(proceed)
	if err := <-first; err != nil {
		t.Fatalf("first call: %v", err)
	}
	// The slot is free again.
	f.createHook = nil
	k, err := NewSecureEnclaveKey()
	if err != nil {
		t.Fatal(err)
	}
	k.Close()
	f.assertNoLeak()
}

// TestFakeSignStuckCounts: with two Signs stuck, the key stays refused until
// both have returned.
func TestFakeSignStuckCounts(t *testing.T) {
	f := installFake(t)
	k, err := NewSecureEnclaveKey()
	if err != nil {
		t.Fatal(err)
	}
	old := secureEnclaveLoadTimeout
	defer func() { secureEnclaveLoadTimeout = old }()
	secureEnclaveLoadTimeout = 100 * time.Millisecond
	var entered atomic.Int32
	release := make(chan struct{})
	f.signHook = func() { entered.Add(1); <-release }
	errs := make(chan error, 2)
	// The fake is not safe for concurrent calls, so the second Sign starts only
	// once the first is parked in the hook; both still overlap before any
	// timeout (the deadline is far longer than the wait).
	secureEnclaveLoadTimeout = 2 * time.Second
	for i := 1; i <= 2; i++ {
		go func() { _, err := k.Sign([]byte("m")); errs <- err }()
		for entered.Load() != int32(i) {
			time.Sleep(time.Millisecond)
		}
	}
	for i := 0; i < 2; i++ {
		if err := <-errs; !isOp(err, "secureenclave-sign-timeout") {
			t.Fatalf("sign: %v", err)
		}
	}
	if c := entered.Load(); c != 2 {
		t.Fatalf("%d signatures entered, want 2", c)
	}
	release <- struct{}{} // one of the two returns; the other is still stuck
	deadline := time.Now().Add(5 * time.Second)
	for k.signStuck.Load() != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("stuck count = %d, want 1", k.signStuck.Load())
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := k.Sign([]byte("m")); !isOp(err, "secureenclave-sign-timeout") {
		t.Fatalf("sign with one still stuck: %v", err)
	}
	if c := entered.Load(); c != 2 {
		t.Errorf("a refused Sign reached the API: %d entered", c)
	}
	release <- struct{}{}
	for k.signStuck.Load() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("stuck count did not return to 0")
		}
		time.Sleep(time.Millisecond)
	}
	k.Close()
	f.assertNoLeak()
}

// TestFakeSignTimeout: a hung Sign returns the sign timeout, further Sign calls
// on that key fail at once, and Close does not wait for the stuck call.
func TestFakeSignTimeout(t *testing.T) {
	f := installFake(t)
	k, err := NewSecureEnclaveKey()
	if err != nil {
		t.Fatal(err)
	}
	old := secureEnclaveLoadTimeout
	defer func() { secureEnclaveLoadTimeout = old }()
	secureEnclaveLoadTimeout = 50 * time.Millisecond
	var entered atomic.Int32
	proceed := make(chan struct{})
	f.signHook = func() { entered.Add(1); <-proceed }
	if _, err := k.Sign([]byte("m")); !isOp(err, "secureenclave-sign-timeout") {
		t.Fatalf("sign: %v", err)
	}
	if _, err := k.Sign([]byte("m")); !isOp(err, "secureenclave-sign-timeout") {
		t.Fatalf("second sign: %v", err)
	}
	if c := entered.Load(); c != 1 {
		t.Errorf("%d signatures reached Security.framework, want 1", c)
	}
	closed := make(chan struct{})
	go func() { k.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close waits for a stuck Sign")
	}
	close(proceed)
	deadline := time.Now().Add(5 * time.Second)
	for {
		k.mu.Lock()
		ref := k.ref
		k.mu.Unlock()
		if ref == 0 && k.signStuck.Load() == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the stuck Sign did not clean up")
		}
		time.Sleep(time.Millisecond)
	}
	f.assertNoLeak()
}

func isOp(err error, op string) bool {
	var e *Error
	return errors.As(err, &e) && e.Op == op
}

func TestFakeLoadSuccessCopiesBlob(t *testing.T) {
	f := installFake(t)
	blob := []byte("a blob")
	k, err := LoadSecureEnclaveKey(blob)
	if err != nil {
		t.Fatal(err)
	}
	blob[0] = 'X'
	if string(k.Blob()) != "a blob" {
		t.Errorf("key shares the caller's blob: %q", k.Blob())
	}
	k.Close()
	f.assertNoLeak()
}

func TestFakeSign(t *testing.T) {
	f := installFake(t)
	zero := &SecureEnclaveKey{}
	if _, err := zero.Sign([]byte("m")); err == nil {
		t.Error("a closed key signed")
	}
	k, err := NewSecureEnclaveKey()
	if err != nil {
		t.Fatal(err)
	}
	before := f.calls
	if _, err := k.Sign(nil); err == nil {
		t.Error("empty message signed")
	} else if e := wantOp(t, err, "secureenclave-sign"); e.Status != -50 {
		t.Errorf("status = %d, want -50", e.Status)
	}
	if f.calls != before {
		t.Errorf("empty message reached the API: %d calls", f.calls-before)
	}
	sig, err := k.Sign([]byte("m"))
	if err != nil || !bytes.Equal(sig, f.sig) {
		t.Fatalf("sig %x err %v", sig, err)
	}

	f.failDataCall = f.dataCalls + 1
	if _, err := k.Sign([]byte("m")); !isOp(err, "secureenclave-data") {
		t.Errorf("data failure: %v", err)
	}
	f.failDataCall, f.failOp, f.errHandle = 0, "sign", true
	if _, err := k.Sign([]byte("m")); err == nil {
		t.Error("sign failure not reported")
	} else if e := wantOp(t, err, "secureenclave-sign"); e.Status != fakeErrCode {
		t.Errorf("status = %d, want %d", e.Status, fakeErrCode)
	}
	k.Close()
	f.assertNoLeak()
}

// TestFakeCloseWaitsForSign: Close during a Sign must not free the key under it.
func TestFakeCloseWaitsForSign(t *testing.T) {
	f := installFake(t)
	k, err := NewSecureEnclaveKey()
	if err != nil {
		t.Fatal(err)
	}
	entered, proceed := make(chan struct{}), make(chan struct{})
	f.signHook = func() { close(entered); <-proceed }
	signed := make(chan error, 1)
	go func() { _, err := k.Sign([]byte("m")); signed <- err }()
	<-entered
	closed := make(chan struct{})
	go func() { k.Close(); close(closed) }()
	select {
	case <-closed: // Close does not wait, but must not free the key yet
	case <-time.After(5 * time.Second):
		t.Fatal("Close blocked behind a Sign in flight")
	}
	k.mu.Lock()
	held := k.ref != 0
	k.mu.Unlock()
	if !held {
		t.Fatal("Close freed the key under a Sign in flight")
	}
	close(proceed)
	if err := <-signed; err != nil {
		t.Fatalf("sign: %v", err)
	}
	// The Sign released the reference on its way out.
	deadline := time.Now().Add(5 * time.Second)
	for {
		k.mu.Lock()
		ref := k.ref
		k.mu.Unlock()
		if ref == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the reference was not released after the last Sign")
		}
		time.Sleep(time.Millisecond)
	}
	if _, err := k.Sign([]byte("m")); err == nil {
		t.Error("Sign after Close succeeded")
	}
	k.Close() // a second Close is harmless
	f.assertNoLeak()
}

func TestBindSE(t *testing.T) {
	registered := 0
	register := func(map[string]uintptr) { registered++ }
	okOpen := func(string) (uintptr, error) { return 1, nil }
	okLookup := func(uintptr, string) (uintptr, error) { return 0x1000, nil }

	boom := errors.New("no framework")
	failOpen := func(string) (uintptr, error) { return 0, boom }
	if err := bindSE(nil, failOpen, okLookup, register); !errors.Is(err, boom) {
		t.Errorf("err = %v, want %v", err, boom)
	}
	if registered != 0 {
		t.Fatal("symbols registered after a failed resolve")
	}
	if err := bindSE(nil, okOpen, okLookup, register); err != nil || registered != 1 {
		t.Errorf("err %v, registered %d", err, registered)
	}
}

func TestResolveSE(t *testing.T) {
	const cf, sec = 1, 2
	opener := func(failCF, failSec bool) func(string) (uintptr, error) {
		return func(path string) (uintptr, error) {
			switch {
			case path == objc.CoreFoundation && failCF:
				return 0, errors.New("cf")
			case path == objc.CoreFoundation:
				return cf, nil
			case failSec:
				return 0, errors.New("sec")
			}
			return sec, nil
		}
	}
	okLookup := func(h uintptr, name string) (uintptr, error) { return 0x1000 + h, nil }

	boom := errors.New("backend")
	if _, err := resolveSE(boom, opener(false, false), okLookup); !errors.Is(err, boom) {
		t.Errorf("backend error: %v", err)
	}
	if _, err := resolveSE(nil, opener(true, false), okLookup); err == nil {
		t.Error("CoreFoundation failure not reported")
	}
	if _, err := resolveSE(nil, opener(false, true), okLookup); err == nil {
		t.Error("Security failure not reported")
	}

	got := map[string]uintptr{}
	addrs, err := resolveSE(nil, opener(false, false), func(h uintptr, name string) (uintptr, error) {
		got[name] = h
		return 0x1000 + h, nil
	})
	if err != nil || len(addrs) != len(seSymbols) {
		t.Fatalf("addrs %d err %v", len(addrs), err)
	}
	if got["CFNumberCreate"] != cf || got["SecKeyCreateSignature"] != sec {
		t.Errorf("symbols looked up in the wrong library: %v", got)
	}

	for _, s := range seSymbols {
		_, err := resolveSE(nil, opener(false, false), func(h uintptr, name string) (uintptr, error) {
			if name == s.name {
				return 0x1000, errors.New("not found")
			}
			return 0x1000, nil
		})
		if err == nil {
			t.Errorf("%s: lookup error not reported", s.name)
		}
		_, err = resolveSE(nil, opener(false, false), func(h uintptr, name string) (uintptr, error) {
			if name == s.name {
				return 0, nil
			}
			return 0x1000, nil
		})
		if err == nil {
			t.Errorf("%s: a null symbol was accepted", s.name)
		}
	}
}
