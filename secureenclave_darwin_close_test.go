//go:build darwin

package keychain

import (
	"sync"
	"testing"
)

// serialise wraps the fake's non-thread-safe calls with one mutex; the
// gate runs before the lock so signatures can be held in flight.
func serialise(f *fakeSE, gate func()) {
	var m sync.Mutex
	inner := f.api()
	s := inner
	s.sign = func(k, d uintptr, e *uintptr) uintptr {
		if gate != nil {
			gate()
		}
		m.Lock()
		defer m.Unlock()
		f.signHook = nil
		return inner.sign(k, d, e)
	}
	s.dataCreate = func(b []byte) uintptr { m.Lock(); defer m.Unlock(); return inner.dataCreate(b) }
	s.dataBytes = func(d uintptr) []byte { m.Lock(); defer m.Unlock(); return inner.dataBytes(d) }
	s.release = func(cf uintptr) { m.Lock(); defer m.Unlock(); inner.release(cf) }
	se = s
}

// TestFakeSignAfterCloseFails: Close returns while a Sign is in
// flight; a Sign started AFTER Close then signs successfully.
func TestFakeSignAfterCloseFails(t *testing.T) {
	f := installFake(t)
	k, err := NewSecureEnclaveKey()
	if err != nil {
		t.Fatal(err)
	}
	entered, proceed := make(chan struct{}, 4), make(chan struct{})
	var first sync.Once
	serialise(f, func() {
		hold := false
		first.Do(func() { hold = true })
		if hold {
			entered <- struct{}{}
			<-proceed
		}
	})
	done := make(chan error, 1)
	go func() { _, err := k.Sign([]byte("m")); done <- err }()
	<-entered
	k.Close() // returns at once
	if _, err := k.Sign([]byte("m")); err == nil {
		t.Errorf("Sign after Close succeeded")
	}
	close(proceed)
	<-done
}

// TestFakeNoLostRelease: two Signs in flight, Close, both return together.
// Count the keys whose reference is never released.
func TestFakeNoLostRelease(t *testing.T) {
	f := installFake(t)
	leaked := 0
	const rounds = 3000
	for i := 0; i < rounds; i++ {
		se = f.api()
		k, err := NewSecureEnclaveKey()
		if err != nil {
			t.Fatal(err)
		}
		var in sync.WaitGroup
		in.Add(2)
		proceed := make(chan struct{})
		serialise(f, func() { in.Done(); <-proceed })
		var out sync.WaitGroup
		for j := 0; j < 2; j++ {
			out.Add(1)
			go func() { defer out.Done(); k.Sign([]byte("m")) }()
		}
		in.Wait()
		closed := make(chan struct{})
		go func() { k.Close(); close(closed) }()
		close(proceed)
		out.Wait()
		<-closed
		k.mu.Lock()
		if k.ref != 0 {
			leaked++
		}
		k.mu.Unlock()
	}
	if leaked > 0 {
		t.Errorf("%d of %d closed keys kept their SecKeyRef after every Sign returned", leaked, rounds)
	}
}
